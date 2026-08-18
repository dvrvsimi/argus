import { resolve } from 'path';

import type { AuditOptions } from './orchestrator-v2.js';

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

  if (typeof opts.scope === 'string' && opts.scope.length > 0) {
    auditOptions.scopeFile = resolve(opts.scope);
  }
  if (typeof opts.immunefi === 'string' && opts.immunefi.length > 0) {
    auditOptions.immunefiUrl = opts.immunefi;
  }
  if (
    opts.effort === 'fast' ||
    opts.effort === 'balanced' ||
    opts.effort === 'thorough'
  ) {
    auditOptions.effortProfile = opts.effort;
  }
  if (opts.memory === false) auditOptions.memoryMode = 'off';
  if (opts.reconNarrow === true) auditOptions.reconNarrow = true;
  if (opts.slotGraphRefresh === true) auditOptions.slotGraphRefresh = true;
  if (opts.executeTarget === true) auditOptions.allowTargetExecution = true;
  if (opts.refusalFallback === true || opts.providerFallback === true || opts.providerAttempts !== undefined) {
    auditOptions.providerRouting = {
      ...(opts.refusalFallback === true ? { refusalFallback: true } : {}),
      ...(opts.providerFallback === true ? { providerFallback: true } : {}),
      ...(opts.providerAttempts !== undefined
        ? { maxAttemptsPerProvider: parseRequiredInteger(opts.providerAttempts, '--provider-attempts', 1) }
        : {}),
    };
  }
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
