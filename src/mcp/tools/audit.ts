/**
 * MCP Audit Tool
 *
 * Runs comprehensive smart contract security audit through MCP interface.
 */

import type { FindingV2 } from '../../types/index.js';
import type { AuditOptions } from '../../orchestrator-v2.js';
import type { ConcreteProviderName } from '../../providers/index.js';
import { resolve } from 'path';
import {
  getPersistedAuditReport,
  listPersistedAuditIds,
} from '../../report/artifact-service.js';

export { listPersistedAuditIds };

// ─── Types ──────────────────────────────────────────────────────────────────

export interface AuditCacheEntry {
  auditId: string;
  startTime: number;
  endTime?: number;
  status: 'running' | 'completed' | 'failed';
  repoPath: string;
  findings: FindingV2[];
  confirmedFindings: FindingV2[];
  reportPath?: string;
  reportMarkdown?: string;
  error?: string;
}

// ─── Cache ──────────────────────────────────────────────────────────────────

/**
 * In-memory cache for audit results.
 * Keyed by audit ID for retrieval by get_finding_details tool.
 */
export const auditCache = new Map<string, AuditCacheEntry>();

export async function getAuditFromCacheOrDisk(auditId: string): Promise<AuditCacheEntry | null> {
  const cached = auditCache.get(auditId);
  if (cached) return cached;

  const persisted = await getPersistedAuditReport(auditId);
  if (!persisted) return null;

  const entry: AuditCacheEntry = {
    auditId,
    startTime: 0,
    endTime: 0,
    status: 'completed',
    repoPath: persisted.repoPath,
    findings: persisted.findings,
    confirmedFindings: persisted.confirmedFindings,
    reportPath: persisted.reportPath,
    reportMarkdown: persisted.reportMarkdown,
  };
  auditCache.set(auditId, entry);
  return entry;
}

export function mapMcpAuditArgsToOptions(args: {
  provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
  recon_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
  hunter_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
  meta_hunter_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
  falsifier_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
  validator_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
  refusal_fallback?: boolean;
  refusal_fallback_provider?: 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
  provider_fallback?: boolean;
  provider_fallback_provider?: 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
  max_attempts_per_provider?: number;
  max_fallback_attempts?: number;
  provider_concurrency?: Partial<Record<ConcreteProviderName, number>>;
  model?: string;
  recon_model?: string;
  hunter_model?: string;
  hunter_adversarial_model?: string;
  meta_hunter_model?: string;
  falsifier_model?: string;
  validator_model?: string;
  chain?: 'evm' | 'solana' | 'stellar';
  scope?: string[];
  exclude?: string[];
  effort?: 'fast' | 'balanced' | 'thorough';
  memory?: boolean;
  recon_narrow?: boolean;
  slot_graph_refresh?: boolean;
  execute_target?: boolean;
  execution_manifest?: string;
  scope_file?: string;
  immunefi_url?: string;
  rpc_url?: string;
  fork_block?: number;
  chain_id?: number;
  poc_work_dir?: string;
  poc_addresses?: Record<string, string>;
}): AuditOptions {
  if (args.falsifier_provider && args.validator_provider &&
      args.falsifier_provider !== args.validator_provider) {
    throw new Error('validator_provider is a deprecated alias of falsifier_provider; their values must match');
  }
  const effectiveFalsifierProvider = args.falsifier_provider ?? args.validator_provider;
  const providerOverrides = {
    ...(args.recon_provider ? { recon: args.recon_provider } : {}),
    ...(args.hunter_provider ? { hunter: args.hunter_provider } : {}),
    ...(args.meta_hunter_provider ? { meta_hunter: args.meta_hunter_provider } : {}),
    ...(effectiveFalsifierProvider ? { falsifier: effectiveFalsifierProvider } : {}),
  };
  if (args.falsifier_model && args.validator_model && args.falsifier_model !== args.validator_model) {
    throw new Error('validator_model is a deprecated alias of falsifier_model; their values must match');
  }
  const effectiveFalsifierModel = args.falsifier_model ?? args.validator_model ?? args.model;
  const modelOverrides = {
    ...((args.recon_model ?? args.model) ? { recon: args.recon_model ?? args.model! } : {}),
    ...((args.hunter_model ?? args.model) ? { hunter: args.hunter_model ?? args.model! } : {}),
    ...((args.hunter_adversarial_model ?? args.model)
      ? { hunter_adversarial: args.hunter_adversarial_model ?? args.model! }
      : {}),
    ...((args.meta_hunter_model ?? args.model) ? { meta_hunter: args.meta_hunter_model ?? args.model! } : {}),
    ...(effectiveFalsifierModel ? { falsifier: effectiveFalsifierModel } : {}),
  };
  const hasPocOption = args.rpc_url !== undefined
    || args.fork_block !== undefined
    || args.chain_id !== undefined
    || args.poc_work_dir !== undefined
    || args.poc_addresses !== undefined;
  if (hasPocOption) {
    throw new Error('PoC execution is unavailable until Forge/fork subprocesses use a separately authorized sandbox runner');
  }
  if (args.execute_target === true && !args.execution_manifest) {
    throw new Error('execution_manifest is required when execute_target is true');
  }
  if (args.execution_manifest && args.execute_target !== true) {
    throw new Error('execution_manifest requires execute_target=true');
  }
  if (args.max_attempts_per_provider !== undefined &&
      (!Number.isSafeInteger(args.max_attempts_per_provider) || args.max_attempts_per_provider <= 0)) {
    throw new Error('max_attempts_per_provider must be a positive safe integer');
  }
  if (args.max_fallback_attempts !== undefined &&
      (!Number.isSafeInteger(args.max_fallback_attempts) || args.max_fallback_attempts <= 0)) {
    throw new Error('max_fallback_attempts must be a positive safe integer');
  }
  if (args.provider_concurrency !== undefined) {
    const allowedProviders = new Set<ConcreteProviderName>([
      'anthropic', 'claude-direct', 'openai', 'codex', 'kimi',
    ]);
    for (const [provider, limit] of Object.entries(args.provider_concurrency)) {
      if (!allowedProviders.has(provider as ConcreteProviderName)) {
        throw new Error(`provider_concurrency contains unknown provider '${provider}'`);
      }
      if (!Number.isSafeInteger(limit) || limit <= 0) {
        throw new Error(`provider_concurrency.${provider} must be a positive safe integer`);
      }
    }
  }
  if (args.refusal_fallback_provider && args.refusal_fallback === false) {
    throw new Error('refusal_fallback_provider cannot be combined with refusal_fallback=false');
  }
  if (args.provider_fallback_provider && args.provider_fallback === false) {
    throw new Error('provider_fallback_provider cannot be combined with provider_fallback=false');
  }

  const hasRoutingOptions = Object.keys(providerOverrides).length > 0 ||
    args.refusal_fallback !== undefined || args.refusal_fallback_provider !== undefined ||
    args.provider_fallback !== undefined || args.provider_fallback_provider !== undefined ||
    args.max_attempts_per_provider !== undefined || args.max_fallback_attempts !== undefined ||
    args.provider_concurrency !== undefined;

  return {
    provider: args.provider,
    providerRouting: hasRoutingOptions ? {
      ...(Object.keys(providerOverrides).length > 0 ? { providerOverrides } : {}),
      ...(args.refusal_fallback !== undefined || args.refusal_fallback_provider
        ? { refusalFallback: args.refusal_fallback ?? true }
        : {}),
      ...(args.refusal_fallback_provider
        ? { refusalFallbackProvider: args.refusal_fallback_provider }
        : {}),
      ...(args.provider_fallback !== undefined || args.provider_fallback_provider
        ? { providerFallback: args.provider_fallback ?? true }
        : {}),
      ...(args.provider_fallback_provider
        ? { providerFallbackProvider: args.provider_fallback_provider }
        : {}),
      ...(args.max_attempts_per_provider !== undefined
        ? { maxAttemptsPerProvider: args.max_attempts_per_provider }
        : {}),
      ...(args.max_fallback_attempts !== undefined
        ? { maxFallbackAttempts: args.max_fallback_attempts }
        : {}),
      ...(args.provider_concurrency !== undefined
        ? { maxConcurrentAttemptsByProvider: { ...args.provider_concurrency } }
        : {}),
    } : undefined,
    modelOverrides: Object.keys(modelOverrides).length > 0 ? modelOverrides : undefined,
    preferredChain: args.chain,
    scope: args.scope,
    exclude: args.exclude,
    effortProfile: args.effort ?? 'balanced',
    memoryMode: args.memory === false ? 'off' : args.memory === true ? 'on' : undefined,
    reconNarrow: args.recon_narrow,
    slotGraphRefresh: args.slot_graph_refresh,
    allowTargetExecution: args.execute_target,
    targetExecutionManifestPath: args.execute_target && args.execution_manifest
      ? resolve(args.execution_manifest)
      : undefined,
    scopeFile: args.scope_file ? resolve(args.scope_file) : undefined,
    immunefiUrl: args.immunefi_url,
  };
}

// ─── Schema ─────────────────────────────────────────────────────────────────

function providerOverrideSchema(role: string) {
  return {
    type: 'string' as const,
    enum: ['auto', 'anthropic', 'claude-direct', 'openai', 'codex', 'kimi'],
    description: `Provider override for ${role}; scoped to this audit.`,
  };
}

const auditCodebaseSchema = {
  type: 'object' as const,
  properties: {
    path: {
      type: 'string',
      description: 'Absolute path to the smart contract codebase',
    },
    provider: {
      type: 'string',
      enum: ['auto', 'anthropic', 'claude-direct', 'openai', 'codex', 'kimi'],
      default: 'auto',
      description: 'Model provider; auto uses credential-aware routing.',
    },
    recon_provider: providerOverrideSchema('recon'),
    hunter_provider: providerOverrideSchema('standard hunters'),
    meta_hunter_provider: providerOverrideSchema('meta-hunters'),
    falsifier_provider: providerOverrideSchema('falsification'),
    validator_provider: providerOverrideSchema('falsification (deprecated alias)'),
    refusal_fallback: { type: 'boolean', description: 'Allow an audit-scoped fallback after a typed provider refusal.' },
    refusal_fallback_provider: {
      type: 'string',
      enum: ['anthropic', 'claude-direct', 'openai', 'codex', 'kimi'],
      description: 'Exact preflighted provider used after a typed refusal or unsalvaged platform filter; implies refusal_fallback=true.',
    },
    provider_fallback: { type: 'boolean', description: 'Allow audit-scoped fallback to a different provider after terminal failure.' },
    provider_fallback_provider: {
      type: 'string',
      enum: ['anthropic', 'claude-direct', 'openai', 'codex', 'kimi'],
      description: 'Exact preflighted provider used after other fallback-eligible failures; implies provider_fallback=true.',
    },
    max_attempts_per_provider: { type: 'integer', minimum: 1, description: 'Maximum runner-visible attempts per provider and logical call.' },
    max_fallback_attempts: { type: 'integer', minimum: 1, description: 'Total recovery-route attempts per logical call.' },
    provider_concurrency: {
      type: 'object',
      description: 'Audit-scoped maximum concurrent physical attempts by provider.',
      properties: {
        anthropic: { type: 'integer', minimum: 1 },
        'claude-direct': { type: 'integer', minimum: 1 },
        openai: { type: 'integer', minimum: 1 },
        codex: { type: 'integer', minimum: 1 },
        kimi: { type: 'integer', minimum: 1 },
      },
      additionalProperties: false,
    },
    model: { type: 'string', description: 'Model override for every task role.' },
    recon_model: { type: 'string', description: 'Model override for recon.' },
    hunter_model: { type: 'string', description: 'Model override for standard hunters.' },
    hunter_adversarial_model: { type: 'string', description: 'Model override for the adversarial hunter.' },
    meta_hunter_model: { type: 'string', description: 'Model override for chain/path meta-hunters.' },
    falsifier_model: { type: 'string', description: 'Model override for falsification.' },
    validator_model: { type: 'string', description: 'Deprecated alias of falsifier_model.' },
    chain: {
      type: 'string',
      enum: ['evm', 'solana', 'stellar'],
      description: 'Target blockchain. Auto-detected if omitted.',
    },
    scope: {
      type: 'array',
      items: { type: 'string' },
      description: 'Glob patterns for files to include (e.g., ["src/**/*.sol"])',
    },
    exclude: {
      type: 'array',
      items: { type: 'string' },
      description: 'Glob patterns for files to exclude (e.g., ["test/**", "mocks/**"])',
    },
    effort: {
      type: 'string',
      enum: ['fast', 'balanced', 'thorough'],
      default: 'balanced',
      description: 'Audit depth: fast=quick scan, balanced=standard audit, thorough=deep analysis',
    },
    memory: { type: 'boolean', description: 'Store this run in local post-run history; stored history never affects audit decisions.' },
    recon_narrow: { type: 'boolean', description: 'Allow recon to reduce the primary hunt set.' },
    slot_graph_refresh: { type: 'boolean', description: 'Force fresh slot-graph extraction.' },
    execute_target: { type: 'boolean', description: 'Run hash-bound Foundry build/tests in the native sandbox; requires execution_manifest.' },
    execution_manifest: { type: 'string', description: 'Operator-authored JSON sealing the target, independent harness, and exact toolchain.' },
    scope_file: { type: 'string', description: 'Explicit scope.txt-compatible file.' },
    immunefi_url: { type: 'string', description: 'Immunefi bounty URL used to acquire and enforce scope.' },
    rpc_url: { type: 'string', description: 'Reserved PoC option; currently rejected because the PoC sandbox runner is unavailable.' },
    fork_block: { type: 'integer', minimum: 0, description: 'Reserved PoC option; currently rejected because the PoC sandbox runner is unavailable.' },
    chain_id: { type: 'integer', minimum: 1, description: 'Reserved PoC option; currently rejected because the PoC sandbox runner is unavailable.' },
    poc_work_dir: { type: 'string', description: 'Reserved PoC workspace option; execution currently fails closed until a sandboxed PoC runner is available.' },
    poc_addresses: {
      type: 'object',
      additionalProperties: { type: 'string' },
      description: 'Reserved PoC option; currently rejected because the PoC sandbox runner is unavailable.',
    },
  },
  required: ['path'],
};

// ─── Tool Definition ────────────────────────────────────────────────────────

export const auditCodebaseTool = {
  name: 'audit_codebase',

  description: `Run comprehensive smart contract security audit.

Supports:
- EVM chains (Solidity, Vyper)
- Solana (Rust, Anchor)
- Stellar (Soroban)

Uses multiple specialized hunter agents with adversarial falsification.
Returns severity-ranked findings with exploit evidence.

Duration: 5-30 minutes depending on codebase size and effort level.

Progress phases:
- recon: Detecting chain, framework, architecture
- hunting: Running specialized vulnerability hunters (multiple rounds)
- falsifying: Verifying findings with adversarial analysis
- reporting: Generating final report`,

  inputSchema: auditCodebaseSchema,

  async handler(args: {
    path: string;
    provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
    recon_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
    hunter_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
    meta_hunter_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
    falsifier_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
    validator_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
    refusal_fallback?: boolean;
    refusal_fallback_provider?: 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
    provider_fallback?: boolean;
    provider_fallback_provider?: 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
    max_attempts_per_provider?: number;
    max_fallback_attempts?: number;
    provider_concurrency?: Partial<Record<ConcreteProviderName, number>>;
    model?: string;
    recon_model?: string;
    hunter_model?: string;
    hunter_adversarial_model?: string;
    meta_hunter_model?: string;
    falsifier_model?: string;
    validator_model?: string;
    chain?: 'evm' | 'solana' | 'stellar';
    scope?: string[];
    exclude?: string[];
    effort?: 'fast' | 'balanced' | 'thorough';
    memory?: boolean;
    recon_narrow?: boolean;
    slot_graph_refresh?: boolean;
    execute_target?: boolean;
    execution_manifest?: string;
    scope_file?: string;
    immunefi_url?: string;
    rpc_url?: string;
    fork_block?: number;
    chain_id?: number;
    poc_work_dir?: string;
    poc_addresses?: Record<string, string>;
  }): Promise<{ content: Array<{ type: 'text'; text: string }>; isError?: boolean }> {
    const startTime = Date.now();

    try {
      // Validate path exists
      const fs = await import('fs/promises');
      const path = await import('path');

      const resolvedPath = path.resolve(args.path);
      const stat = await fs.stat(resolvedPath).catch(() => null);

      if (!stat || !stat.isDirectory()) {
        throw new Error(`Path does not exist or is not a directory: ${resolvedPath}`);
      }

      // Dynamic import to avoid loading heavy dependencies until needed
      const { audit } = await import('../../orchestrator-v2.js');

      // Run the audit - now returns structured result
      const result = await audit(
        resolvedPath,
        undefined,
        mapMcpAuditArgsToOptions(args),
      );

      // Cache the result for get_finding_details
      const cacheEntry: AuditCacheEntry = {
        auditId: result.auditId,
        startTime,
        endTime: Date.now(),
        status: 'completed',
        repoPath: resolvedPath,
        findings: result.findings,
        confirmedFindings: result.confirmedFindings,
        reportPath: result.reportPath,
        reportMarkdown: result.reportMarkdown,
      };
      auditCache.set(result.auditId, cacheEntry);

      // Build summary response
      const confirmed = result.confirmedFindings;
      const summary = {
        audit_id: result.auditId,
        status: 'completed',
        duration_ms: result.durationMs,
        path: resolvedPath,
        chain: result.chain,
        files_analyzed: result.filesAnalyzed,
        cost_usd: result.totalCostUsd,
        post_run_warnings: result.postRunWarnings,
        findings_summary: {
          total: result.findings.length,
          confirmed: confirmed.length,
          by_severity: {
            critical: confirmed.filter((f) => f.severity === 'critical').length,
            high: confirmed.filter((f) => f.severity === 'high').length,
            medium: confirmed.filter((f) => f.severity === 'medium').length,
            low: confirmed.filter((f) => f.severity === 'low').length,
            info: confirmed.filter((f) => f.severity === 'info').length,
          },
        },
        findings: confirmed.map((f) => ({
          id: f.id,
          type: f.type,
          severity: f.severity,
          file: f.file,
          function: f.function,
          lines: f.lines,
          description: f.description?.slice(0, 200) ?? f.brokenAssumption?.slice(0, 200) ?? '',
        })),
        report_path: result.reportPath,
        next_steps: [
          `Use get_finding_details(audit_id="${result.auditId}", finding_id="<ID>") to see full finding details`,
          `Use resource argus://audits/${result.auditId}/report to get the full markdown report`,
        ],
      };

      return {
        content: [{ type: 'text', text: JSON.stringify(summary, null, 2) }],
      };
    } catch (error) {
      const errorMsg = error instanceof Error ? error.message : String(error);

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                status: 'failed',
                error: errorMsg,
                duration_ms: Date.now() - startTime,
              },
              null,
              2,
            ),
          },
        ],
        isError: true,
      };
    }
  },
};
