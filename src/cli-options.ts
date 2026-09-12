import { resolve } from 'path';

import type { AuditOptions } from './orchestrator-v2.js';
import type { ModelRole } from './engine/sdk-client.js';
import type { ConcreteProviderName, ProviderName, ProviderRole } from './providers/index.js';
import { validateAuditScopeOptions } from './audit-options-validation.js';
import { CliUsageError } from './cli-errors.js';

export const PROVIDER_NAMES = ['auto', 'anthropic', 'claude-direct', 'openai', 'codex', 'kimi'] as const;
export const CONCRETE_PROVIDER_NAMES = ['anthropic', 'claude-direct', 'openai', 'codex', 'kimi'] as const;
export const AUDIT_EFFORTS = ['fast', 'balanced', 'thorough'] as const;
export const PROTOCOL_CONTEXT_MODES = ['legacy-full', 'projected'] as const;

function requiredChoice<T extends string>(
  value: unknown,
  name: string,
  choices: readonly T[],
): T {
  if (typeof value === 'string' && choices.includes(value as T)) return value as T;
  throw new CliUsageError(`${name} must be one of: ${choices.join(', ')}`);
}

function optionalString(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return trimmed || undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function extractOpts(value: unknown): Record<string, unknown> {
  if (isRecord(value) && typeof value.opts === 'function') {
    const normalized = value.opts();
    if (isRecord(normalized)) return normalized;
  }
  return {};
}

function stripCommanderArtifacts(value: Record<string, unknown>): Record<string, unknown> {
  const { opts: _opts, ...rest } = value;
  return rest;
}

function stringArray(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const normalized = value
    .filter((item): item is string => typeof item === 'string')
    .map((item) => item.trim())
    .filter(Boolean);
  return normalized.length > 0 ? normalized : undefined;
}

function parseRequiredInteger(value: unknown, name: string, minimum: number): number {
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < minimum) {
    throw new CliUsageError(`${name} must be a safe integer greater than or equal to ${minimum}`);
  }
  return parsed;
}

function parseProviderConcurrency(
  value: unknown,
): Partial<Record<ConcreteProviderName, number>> | undefined {
  if (value === undefined) return undefined;
  const entries = typeof value === 'string' ? [value] : value;
  if (!Array.isArray(entries) || entries.length === 0) {
    throw new CliUsageError('--provider-concurrency requires at least one provider=count entry');
  }

  const limits: Partial<Record<ConcreteProviderName, number>> = {};
  for (const rawEntry of entries) {
    if (typeof rawEntry !== 'string') {
      throw new CliUsageError('--provider-concurrency entries must use provider=count');
    }
    const match = /^([^=]+)=([^=]+)$/u.exec(rawEntry.trim());
    if (!match) throw new CliUsageError('--provider-concurrency entries must use provider=count');
    const provider = requiredChoice(match[1], '--provider-concurrency provider', CONCRETE_PROVIDER_NAMES) as ConcreteProviderName;
    if (limits[provider] !== undefined) {
      throw new CliUsageError(`--provider-concurrency specifies '${provider}' more than once`);
    }
    limits[provider] = parseRequiredInteger(match[2], `--provider-concurrency ${provider}`, 1);
  }
  return limits;
}

export function normalizeCommandOptions(
  options: unknown,
  command?: unknown,
): Record<string, unknown> {
  const fromOptions = isRecord(options) ? stripCommanderArtifacts(options) : {};
  const fromCommand = extractOpts(command);
  const fromOptionsCommand = extractOpts(options);

  return {
    ...fromOptions,
    ...fromOptionsCommand,
    ...fromCommand,
  };
}

export function buildAuditOptions(options: unknown): AuditOptions {
  const opts = normalizeCommandOptions(options);
  const auditOptions: AuditOptions = {};

  if (opts.provider !== undefined) {
    auditOptions.provider = requiredChoice(opts.provider, '--provider', PROVIDER_NAMES) as ProviderName;
  }

  const scopeFile = optionalString(opts.scope);
  if (scopeFile) auditOptions.scopeFile = resolve(scopeFile);
  const immunefiUrl = optionalString(opts.immunefi);
  if (immunefiUrl) auditOptions.immunefiUrl = immunefiUrl;
  if (opts.effort !== undefined) {
    auditOptions.effortProfile = requiredChoice(opts.effort, '--effort', AUDIT_EFFORTS);
  }
  if (opts.protocolContextMode !== undefined) {
    auditOptions.protocolContextMode = requiredChoice(
      opts.protocolContextMode,
      '--protocol-context-mode',
      PROTOCOL_CONTEXT_MODES,
    );
  }
  if (opts.memory === false) auditOptions.memoryMode = 'off';
  if (opts.reconNarrow === true) auditOptions.reconNarrow = true;
  if (opts.slotGraphRefresh === true) auditOptions.slotGraphRefresh = true;
  const executionManifest = optionalString(opts.executionManifest);
  if (opts.executeTarget === true) {
    if (!executionManifest) {
      throw new CliUsageError('--execution-manifest is required with --execute-target');
    }
    auditOptions.allowTargetExecution = true;
    auditOptions.targetExecutionManifestPath = resolve(executionManifest);
  } else if (executionManifest) {
    throw new CliUsageError('--execution-manifest requires --execute-target');
  }
  const verdictStorePath = optionalString(opts.verdictStore);
  if (verdictStorePath) auditOptions.verdictStorePath = resolve(verdictStorePath);
  const providerOverrideInputs: Array<[ProviderRole, unknown]> = [
    ['recon', opts.reconProvider],
    ['hunter', opts.hunterProvider],
    ['meta_hunter', opts.metaHunterProvider],
  ];
  const providerOverrides: Partial<Record<ProviderRole, ProviderName>> = {};
  for (const [role, value] of providerOverrideInputs) {
    if (value === undefined) continue;
    providerOverrides[role] = requiredChoice(value, `--${role.replace(/_/gu, '-')}-provider`, PROVIDER_NAMES) as ProviderName;
  }
  const falsifierProvider = opts.falsifierProvider === undefined
    ? undefined
    : requiredChoice(opts.falsifierProvider, '--falsifier-provider', PROVIDER_NAMES);
  const validatorProvider = opts.validatorProvider === undefined
    ? undefined
    : requiredChoice(opts.validatorProvider, '--validator-provider', PROVIDER_NAMES);
  if (falsifierProvider && validatorProvider && falsifierProvider !== validatorProvider) {
    throw new CliUsageError('--validator-provider is a deprecated alias of --falsifier-provider; their values must match');
  }
  const effectiveFalsifierProvider = falsifierProvider ?? validatorProvider;
  if (effectiveFalsifierProvider) providerOverrides.falsifier = effectiveFalsifierProvider;

  const refusalFallbackProvider = opts.refusalFallbackProvider === undefined
    ? undefined
    : requiredChoice(
        opts.refusalFallbackProvider,
        '--refusal-fallback-provider',
        CONCRETE_PROVIDER_NAMES,
      ) as ConcreteProviderName;
  if (refusalFallbackProvider && opts.refusalFallback === false) {
    throw new CliUsageError('--refusal-fallback-provider cannot be combined with disabled refusal fallback');
  }
  const providerFallbackProvider = opts.providerFallbackProvider === undefined
    ? undefined
    : requiredChoice(
        opts.providerFallbackProvider,
        '--provider-fallback-provider',
        CONCRETE_PROVIDER_NAMES,
      ) as ConcreteProviderName;
  if (providerFallbackProvider && opts.providerFallback === false) {
    throw new CliUsageError('--provider-fallback-provider cannot be combined with disabled provider fallback');
  }
  const maxConcurrentAttemptsByProvider = parseProviderConcurrency(opts.providerConcurrency);
  if (
    opts.refusalFallback === true ||
    refusalFallbackProvider !== undefined ||
    opts.providerFallback === true ||
    providerFallbackProvider !== undefined ||
    opts.providerAttempts !== undefined ||
    opts.fallbackAttempts !== undefined ||
    maxConcurrentAttemptsByProvider !== undefined ||
    Object.keys(providerOverrides).length > 0
  ) {
    auditOptions.providerRouting = {
      ...(opts.refusalFallback === true || refusalFallbackProvider
        ? { refusalFallback: true }
        : {}),
      ...(refusalFallbackProvider ? { refusalFallbackProvider } : {}),
      ...(opts.providerFallback === true || providerFallbackProvider
        ? { providerFallback: true }
        : {}),
      ...(providerFallbackProvider ? { providerFallbackProvider } : {}),
      ...(opts.providerAttempts !== undefined
        ? { maxAttemptsPerProvider: parseRequiredInteger(opts.providerAttempts, '--provider-attempts', 1) }
        : {}),
      ...(opts.fallbackAttempts !== undefined
        ? { maxFallbackAttempts: parseRequiredInteger(opts.fallbackAttempts, '--fallback-attempts', 1) }
        : {}),
      ...(maxConcurrentAttemptsByProvider ? { maxConcurrentAttemptsByProvider } : {}),
      ...(Object.keys(providerOverrides).length > 0 ? { providerOverrides } : {}),
    };
  }

  const globalModel = optionalString(opts.model);
  const modelInputs: Array<[ModelRole, unknown]> = [
    ['recon', opts.reconModel],
    ['hunter', opts.hunterModel],
    ['hunter_adversarial', opts.hunterAdversarialModel],
    ['meta_hunter', opts.metaHunterModel],
  ];
  const modelOverrides: Partial<Record<ModelRole, string>> = {};
  for (const [role, value] of modelInputs) {
    const model = optionalString(value) ?? globalModel;
    if (model) modelOverrides[role] = model;
  }
  const falsifierModel = optionalString(opts.falsifierModel);
  const validatorModel = optionalString(opts.validatorModel);
  if (falsifierModel && validatorModel && falsifierModel !== validatorModel) {
    throw new CliUsageError('--validator-model is a deprecated alias of --falsifier-model; their values must match');
  }
  const effectiveFalsifierModel = falsifierModel ?? validatorModel ?? globalModel;
  if (effectiveFalsifierModel) modelOverrides.falsifier = effectiveFalsifierModel;
  if (Object.keys(modelOverrides).length > 0) auditOptions.modelOverrides = modelOverrides;
  const include = stringArray(opts.include);
  if (include) auditOptions.scope = include;

  const exclude = stringArray(opts.exclude);
  if (exclude) auditOptions.exclude = exclude;

  const hasPocOption = opts.rpcUrl !== undefined || opts.forkBlock !== undefined || opts.chainId !== undefined || opts.pocWorkDir !== undefined;
  if (hasPocOption) {
    throw new CliUsageError('PoC execution is unavailable until Forge/fork subprocesses use a separately authorized sandbox runner');
  }

  validateAuditScopeOptions(auditOptions);
  return auditOptions;
}
