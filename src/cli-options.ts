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
  // options is already normalized by the CLI before calling this
  const opts = options as Record<string, unknown>;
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

  return auditOptions;
}
