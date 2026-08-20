import { resolve } from 'path';

import type { AuditOptions } from './orchestrator-v2.js';
import type { ModelRole } from './engine/sdk-client.js';
import type { ProviderName, ProviderRole } from './providers/index.js';

export const PROVIDER_NAMES = ['auto', 'anthropic', 'claude-direct', 'openai', 'codex', 'kimi'] as const;
export const AUDIT_EFFORTS = ['fast', 'balanced', 'thorough'] as const;

function requiredChoice<T extends string>(
  value: unknown,
  name: string,
  choices: readonly T[],
): T {
  if (typeof value === 'string' && choices.includes(value as T)) return value as T;
  throw new Error(`${name} must be one of: ${choices.join(', ')}`);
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
    throw new Error(`${name} must be a safe integer greater than or equal to ${minimum}`);
  }
  return parsed;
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

  if (typeof opts.scope === 'string' && opts.scope.length > 0) {
    auditOptions.scopeFile = resolve(opts.scope);
  }
  if (typeof opts.immunefi === 'string' && opts.immunefi.length > 0) {
    auditOptions.immunefiUrl = opts.immunefi;
  }
  if (opts.effort !== undefined) {
    auditOptions.effortProfile = requiredChoice(opts.effort, '--effort', AUDIT_EFFORTS);
  }
  if (opts.memory === false) auditOptions.memoryMode = 'off';
  if (opts.reconNarrow === true) auditOptions.reconNarrow = true;
  if (opts.slotGraphRefresh === true) auditOptions.slotGraphRefresh = true;
  if (opts.executeTarget === true) auditOptions.allowTargetExecution = true;
  const verdictStorePath = optionalString(opts.verdictStore);
  if (verdictStorePath) auditOptions.verdictStorePath = resolve(verdictStorePath);
  const providerOverrideInputs: Array<[ProviderRole, unknown]> = [
    ['recon', opts.reconProvider],
    ['hunter', opts.hunterProvider],
    ['meta_hunter', opts.metaHunterProvider],
    ['falsifier', opts.falsifierProvider],
    ['validator', opts.validatorProvider],
  ];
  const providerOverrides: Partial<Record<ProviderRole, ProviderName>> = {};
  for (const [role, value] of providerOverrideInputs) {
    if (value === undefined) continue;
    providerOverrides[role] = requiredChoice(value, `--${role.replace(/_/gu, '-')}-provider`, PROVIDER_NAMES) as ProviderName;
  }
  if (
    opts.refusalFallback === true ||
    opts.providerFallback === true ||
    opts.providerAttempts !== undefined ||
    Object.keys(providerOverrides).length > 0
  ) {
    auditOptions.providerRouting = {
      ...(opts.refusalFallback === true ? { refusalFallback: true } : {}),
      ...(opts.providerFallback === true ? { providerFallback: true } : {}),
      ...(opts.providerAttempts !== undefined
        ? { maxAttemptsPerProvider: parseRequiredInteger(opts.providerAttempts, '--provider-attempts', 1) }
        : {}),
      ...(Object.keys(providerOverrides).length > 0 ? { providerOverrides } : {}),
    };
  }

  const globalModel = optionalString(opts.model);
  const modelInputs: Array<[ModelRole, unknown]> = [
    ['recon', opts.reconModel],
    ['hunter', opts.hunterModel],
    ['hunter_adversarial', opts.hunterAdversarialModel],
    ['meta_hunter', opts.metaHunterModel],
    ['falsifier', opts.falsifierModel],
    ['validator', opts.validatorModel],
  ];
  const modelOverrides: Partial<Record<ModelRole, string>> = {};
  for (const [role, value] of modelInputs) {
    const model = optionalString(value) ?? globalModel;
    if (model) modelOverrides[role] = model;
  }
  if (Object.keys(modelOverrides).length > 0) auditOptions.modelOverrides = modelOverrides;
  const include = stringArray(opts.include);
  if (include) auditOptions.scope = include;

  const exclude = stringArray(opts.exclude);
  if (exclude) auditOptions.exclude = exclude;

  const hasPocOption = opts.rpcUrl !== undefined || opts.forkBlock !== undefined || opts.chainId !== undefined || opts.pocWorkDir !== undefined;
  if (hasPocOption) {
    if (!opts.rpcUrl || opts.forkBlock === undefined || opts.chainId === undefined) {
      throw new Error('--rpc-url, --fork-block, and --chain-id are required together for PoC generation');
    }
    auditOptions.poc = {
      rpcUrl: String(opts.rpcUrl),
      blockNumber: parseRequiredInteger(opts.forkBlock, '--fork-block', 0),
      chainId: parseRequiredInteger(opts.chainId, '--chain-id', 1),
      addresses: {},
      ...(typeof opts.pocWorkDir === 'string' && opts.pocWorkDir.length > 0
        ? { workDir: resolve(opts.pocWorkDir) }
        : {}),
    };
  }

  return auditOptions;
}
